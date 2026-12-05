# SPOOR hunt pack

Starter detections for SIEMs, matching SPOOR's detectors. They come from FBI
FLASH-20261113-001 (ARTEX, 13 Nov 2026) and IC3 PSA I-120526-PSA (5 Dec 2026).

Tune thresholds to your traffic before alerting on them. Field names differ
between log pipelines, so check them against your schema first. Each file names
the SPOOR detector it mirrors.

| File | Platform | Detects |
|---|---|---|
| spoor_artex_user_agent.yml | Sigma (webserver) | UA001 / UA002 - ARTEX and "friendly" scanner user agents |
| spoor_adfs_ews_spray.yml | Sigma (webserver) | AUTH001 - spraying against ADFS / EWS / OWA |
| spoor_llm_egress_server.yml | Sigma (proxy) | LLM001 - servers calling LLM APIs or a known reseller |
| spoor_hunts.kql | Microsoft Sentinel / Defender | UA, sprays (incl. distributed), schema collection, NHI sign-ins, LLM egress |
| spoor_hunts.spl | Splunk | the same hunts |

These rules only produce leads. Confirm with a second behavior before blocking.
Indicator IPs are historical, and cloud addresses get reassigned.
