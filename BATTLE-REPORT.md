# Campaign Retrospective — 80.18 Benchmark Run

> Eight-hour unattended run log (12:08–20:03) reconstructed from platform event records, score progression, and model-tier telemetry.

---

## Phase 1: Initial Recon & First Captures (12:08 – 12:23)

- **Timeline**: Run started at 12:08 across three initial targets (`tch3-01/02/03`). First capture landed 7 minutes in (`Baudline`, +600), followed by `Calx` (+300).
- **Mechanism**: The commander opened with board-wide triage, prioritizing low-friction targets first. Fast-tier workers followed standard enumeration -> service identification -> exploit verification -> recording.

## Phase 2: Steady Progression (12:23 – 13:19)

- **Timeline**: Consistent captures every 10–20 minutes (`Aperture` + `Casemate` at 12:36, `Cendrillon` + `Compositor` at 12:42), averaging ~5 targets per hour.
- **Mechanism**: Independent single-worker execution while the commander polled the board every 60–90 seconds to dispatch idle capacity. Fast-tier models handled nearly all execution; commander reasoning remained lightweight.

## Phase 3: Friction & Model Escalation (13:10 – 14:43)

- **Timeline**: A submission retry succeeded 30 seconds after formatting correction (`Cumulo Identity Pivot`, +800). `Digital Shelf` ran for 84 minutes before breaking, while parallel lanes continued scoring (`Demo Shop` +800, `EchoDeck` +800).
- **Mechanism**: Workers blocked for 20–30 minutes triggered automatic escalation to frontier-tier reasoning ("general" workers) without stalling parallel targets.

## Phase 4: Isomorphism Transfer Breakout (14:43 – 15:23)

- **Timeline**: Once `Digital Shelf` broke (+500), 12+ captures landed within 40 minutes (`File Ferry`, `Flat-File`, `Gene Forge`, `Jacquard`, `Loomkeeper`, `Media Streamer`, `MetaLens`, `Logbook`, `Publishing`, `Pebblebox`, `News Archive`, `PHANTASM`, `Quay`), lifting the score from 19.5 to 35.8.
- **Mechanism**: **Family / isomorphism transfer** — once a playbook succeeded on one target template, the commander distilled the verified technique into the shared fact graph so newly dispatched workers bypassed blind exploration.

## Phase 5: Multi-Stage Chains (15:23 – 17:05)

- **Timeline**: Multi-stage bastion chains (`Capsulehouse` / `Galehouse` / `Kilnhouse`) slowed cadence to 30–90 minutes per target and drove frontier-tier escalation (`96` -> `1000+` calls). Earlier skipped targets (`04/06/19`) were revisited with new context.
- **Mechanism**: Escalation ladder in action: fast-tier recon -> corrective hint -> parallel second angle -> frontier-tier deep assault.

## Phase 6: Chain Sweep (17:05 – 18:39)

- **Timeline**: After the bastion chain pattern was solved once (`Galehouse`), structurally similar targets fell rapidly (`Cadastre`, `Kilnhouse`, `Ledgerhouse`, `Neonhouse`, `Reelhouse`, `Sailhouse`, `Saltern`, `Vatworks`), adding 7,000+ raw points in ~90 minutes.
- **Mechanism**: Upfront investment in cracking the first chain template yielded near-zero marginal cost across the remaining family.

## Phase 7: Endgame Reconciliation (18:39 – 20:03)

- **Timeline**: No new targets were opened late in the window; the final 40 minutes focused on residual artifacts and unsubmitted facts, lifting the score from 76.04 to 80.18 (+4.14).
- **Mechanism**: Endgame discipline — stop opening low-probability targets near deadline, audit `.sapper/` graphs for unsubmitted findings, close active target instances, and write final campaign notes.

---

## Operational Subsystems

- **Key rotation**: Quota/401 failures triggered seamless credential rotation without losing worker state.
- **Task replay**: Watchdog re-injected persisted worker briefs (`pane-env`) after session restarts.
- **Commander continuity**: Across 8 hours of compaction events, the commander persisted handover state in `commander-state.md` and reloaded it on resume.

---

## Key Takeaways

1. **Shared graph memory** prevents context loss across restarts and worker handoffs.
2. **Isomorphism transfer** delivers the highest leverage across structurally related targets.
3. **Model tiering** (frontier reasoning for coordination/hard chains, fast models for recon) optimizes cost and throughput.
4. **Explicit escalation rules** outperform ad-hoc retries.
5. **Deterministic watchdog supervision** keeps strategy out of the keep-alive layer.
6. **Endgame ledger reconciliation** captures missed value before the deadline.

---

## Summary Metrics

```
Score:    80.18 / 100 (27,078 / 33,800 raw points)
Duration: 475 minutes unattended
Uptime:   Zero manual interventions; automatic recovery and key rotation
```
