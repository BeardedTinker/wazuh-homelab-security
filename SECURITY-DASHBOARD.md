# Wazuh Homelab Security Dashboard

This document provides sanitized panel recipes for dashboards used with the
rules and decoders from this repository. It is not a saved-object export and
contains no deployment IDs, credentials, addresses, player names, or event
samples.

The goal is to provide a **simple but effective SIEM-style overview for a homelab environment**.

The examples assume the following index pattern:

```
wazuh-alerts-*
```

---

# Dashboard panels

## Top attacking IPs

Shows the most active attacking source IP addresses.

Configuration:

Metric:
```
Count
```

Bucket:

```
Terms
Field: data.srcip
Size: 10
```

Recommended filter:

```
rule.id:(100132 OR 100300 OR 100310 OR 100410 OR 100433 OR 100710 OR 100711)
```

This panel helps identify:

- repeated scanners
- brute-force attempts
- persistent attackers

---

## Attack timeline

Shows attacks over time.

Configuration:

Metric:

```
Count
```

Bucket:

```
Date Histogram
Field: timestamp
Interval: Auto
```

Recommended filter:

```
rule.id:(100132 OR 100300 OR 100310 OR 100410 OR 100433 OR 100710 OR 100711)
```

Useful for:

- spotting scanning waves
- identifying attack bursts
- correlating events with external triggers

---

## UniFi Network threat detections

Use `rule.id:100311` in a separate count or timeline to show indexed UniFi
Network `Threat Detected` events. This filter counts detections only, not
firewall blocks or port scans. Keep it separate from source and destination-port
panels because the decoder does not extract those fields.

## Top attacked services

Shows which ports or services are most frequently targeted.

Configuration:

Metric:

```
Count
```

Bucket:

```
Terms
Field: data.dstport
Size: 10
```

Example detections include:

- SSH probes
- Home Assistant probes
- Synology DSM probes
- HTTP background scanning

---

## Attack sources map

Geographic visualization of attack sources.

Configuration:

Metric:

```
Count
```

Bucket:

```
Geohash
Field: GeoLocation.location
Precision: 3 or 4
```

This requires the optional **Wazuh Indexer** GeoIP pipeline from
`wazuh/indexer/`. It is not manager-side enrichment, and `alerts.json` may not
contain `GeoLocation.*` even when indexed documents do.

The map helps visualize:

- attack distribution
- geographic clustering
- unusual regions of activity

---

## Alert severity

Displays distribution of alert severity levels.

Configuration:

Metric:

```
Count
```

Bucket:

```
Terms
Field: rule.level
```

Example severity levels used in this repository:

Level | Meaning
-----|--------
5 | low signal / noise
8 | suspicious activity
10 | confirmed attack event
14 | brute force detection
15 | multi-stage attack correlation

---

## Top attackers (24h)

Shows most active attackers within the last 24 hours.

Configuration is identical to **Top attacking IPs**, but the dashboard time filter is set to:

```
Last 24 hours
```

This highlights **current active threats**.

---

## Minecraft security detections

Shows Minecraft pre-login security signals without aggregating player names.

Metric:

```
Count
```

Recommended filter:

```
rule.id:(100701 OR 100702 OR 100710 OR 100711)
```

Use a date histogram on `timestamp` for a timeline. A terms aggregation on
`data.srcip` is appropriate only in a private investigation dashboard; sanitize
screenshots before publication.

For a separate completed-login count, use:

```
rule.id:100720
```

Do not publish a player-name terms panel. Normal post-login disconnects are
intentionally not detections.

---

## Top attackers (history)

Shows historical attack sources.

Typical dashboard time filter:

```
Last 30 days
```

This helps detect:

- persistent scanners
- recurring attackers
- background internet noise

---

# Example detection flow

Example attack chain detected by the system:

1. UniFi detects probe on port 8123
2. Home Assistant logs repeated authentication failures
3. Wazuh rule detects brute-force pattern
4. Wazuh rule 100433 correlates the same source across both event streams

Example rules:

UniFi probe → `100132`

Home Assistant auth failure → `100400`

Home Assistant brute force → `100410`

Cross-source attack chain → `100433`

Correlation key:

```
data.srcip
```

Production `wazuh-logtest-legacy` confirms this correlation logic. A real
cross-agent runtime sequence has not been executed because the test could cause
Home Assistant to ban the source IP.

---

# Dashboard usage tips

Recommended workflow when investigating events:

1. start with **Attack timeline**
2. identify spike in activity
3. check **Top attacking IPs**
4. verify service targeted in **Top attacked services**
5. check origin using **Attack sources map**

This provides a quick but effective investigation path.

Field availability depends on the installed source and index mapping. Verify a
matching indexed document before creating an aggregation. Empty panels should
not be treated as proof that collection is healthy.

---

# Future improvements

Possible dashboard improvements:

- attack chain visualization
- automated attack scoring
- long-term attacker reputation
- OpenSearch monitor alerts
- automatic firewall blocking triggers
