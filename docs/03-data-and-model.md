# 03 — Data, Scenarios, and Model Evaluation

## 1. Synthetic Data Generation (`securelog/generator.py`)
- **Duration & Accounts:** 14 days (`2026-01-01` to `2026-01-14` UTC), 50 synthetic accounts (`user_001`–`user_050`), no PII.
- **Reproducibility:** Fixed `seed=42`.
- **IP Ranges:** Strictly RFC 5737 documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- **Generated Volume:** `1146` total events (`972` normal, `174` attack).

### Attack Scenarios
1. **Brute Force (`92` events):** 25–35 rapid failed attempts against a target account from one attacker IP.
2. **Password Spraying (`40` events):** Single failed attempt per account across 20 accounts from one IP.
3. **Impossible Travel (`4` attack events):** Successful login from a distant country 6–18 minutes after a legitimate home-country login.
4. **Successful Login After Failures (`38` events):** 6–10 rapid failures followed by a successful login from the same attacker IP.

## 2. Log Parsing & 10-Minute Feature Engineering
- `parser.py` validates every row and isolates corrupted rows without stopping valid ingestion.
- `features.py` sorts events chronologically by `timestamp_utc` and aggregates per `(account, 10-minute window)`:
  - `failures_count`, `successes_count`, `distinct_source_ips`, `distinct_countries`, `off_hours_activity` (outside `07:00–19:00` local time in the login country).

## 3. Detection Rules (`securelog/rules.py`)
| Rule Name | Default Threshold | Severity | Status |
| --- | --- | --- | --- |
| Brute Force | `failures_count >= 10` | `HIGH` | `Confirmed Threat` |
| Successful Login After Failures | `failures_count >= 5` & `successes_count >= 1` | `CRITICAL` | `Confirmed Threat` |
| Password Spraying | 5+ accounts failing from one source IP | `HIGH` | `Needs Review` |
| Multiple Source IPs | `distinct_source_ips >= 3` | `MEDIUM` | `Needs Review` |
| Impossible Travel | Successful logins from 2+ countries within 60 minutes | `HIGH` | `Needs Review` |
| Unusual Login Hours | `off_hours_activity >= 1` | `LOW` | `Needs Review` |

`detect_alerts` applies every rule except Unusual Login Hours over a sliding window (60 minutes for Impossible Travel, 10 for the rest), so a burst cannot hide on a window boundary. Successful Login After Failures requires the success to come after the failures.

## 4. Isolation Forest & Chronological Split (`securelog/model.py`)
- **No Random Split / No Label Leakage:** `scenario` and `is_attack` are strictly excluded.
- **Days 1–7 (Train):** `484` windows used to fit `IsolationForest(n_estimators=200, contamination=0.05, random_state=42)`.
- **Days 8–10 (Validation):** `211` windows used to select the 5th-percentile `score_samples` threshold (`-0.618430`). Lower `score_samples` values indicate stronger anomalies.
- **Days 11–14 (Test):** `325` windows (`42` attack windows, `283` normal windows).

## 5. Actual Evaluation Results (Days 11–14)
| Detector | TP | FP | TN | FN | Precision | Recall | F1-Score |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Rule-Based Detection | 42 | 22 | 261 | 0 | 0.6562 | 1.0000 | 0.7925 |
| Isolation Forest | 42 | 14 | 269 | 0 | 0.7500 | 1.0000 | 0.8571 |

- **Per-Scenario Recall on Test Windows:**
  - `brute_force`: `0` windows in Days 11–14 (`NaN`).
  - `password_spraying` (`40` windows): Rules `1.0000` (`40/40`), Isolation Forest `1.0000` (`40/40`).
  - `impossible_travel` (`1` window): Rules `1.0000` (`1/1`), Isolation Forest `1.0000` (`1/1`).
  - `success_after_failures` (`1` window): Rules `1.0000` (`1/1`), Isolation Forest `1.0000` (`1/1`).
