# Before/after examples: base_zeroshot vs tuned_r3a

5 of 1021 frozen 2026 test CVEs with 150-500-character, non-kernel descriptions, drawn with random seed 0 (not chosen by hand). Raw model output, same prompt and decoding.

## CVE-2026-22690 (published 2026-01-10)

```text
Vulnerability description:
pypdf is a free and open-source pure-python PDF library. Prior to version 6.6.0, pypdf has possible long runtimes for missing /Root object with large /Size values. An attacker who uses this vulnerability can craft a PDF which leads to possibly long runtimes for actually invalid files. This can be achieved by omitting the /Root entry in the trailer, while using a rather large /Size value. Only the non-strict reading mode is affected. This issue has been patched in version 6.6.0.
```

- **NIST:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L` = 5.3 MEDIUM; CWE none
- **Base Qwen3-1.7B:** `{ "vector": "CVSS:3.1/AV:N/AC:L/PR:NORMAL/UI:N/ S:U/C:H/I:N/A:N", "cwe": "CWE-2023-34224" }` (no valid vector)
- **ScoreGap:** `{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "cwe": "CWE-400"}` (7.5 HIGH, 7/8 metrics match NIST)

## CVE-2026-24502 (published 2026-03-03)

```text
Vulnerability description:
Dell Command | Intel vPro Out of Band, versions prior to 4.7.0, contain an Uncontrolled Search Path Element vulnerability. A low privileged attacker with local access could potentially exploit this vulnerability, leading to Elevation of privileges.
```

- **NIST:** `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 7.8 HIGH; CWE none
- **Base Qwen3-1.7B:** `{ "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-223" }` (7.5 HIGH, 4/8 metrics match NIST)
- **ScoreGap:** `{"vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "cwe": "CWE-427"}` (7.8 HIGH, 8/8 metrics match NIST)

## CVE-2026-49200 (published 2026-05-29)

```text
Vulnerability description:
The acer_cgi.log file in the device firmware is accessible without authentication via the web interface. This file contains cleartext login credentials (for web and Telnet), leading to unauthorized system access.
```

- **NIST:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 CRITICAL; CWE none
- **Base Qwen3-1.7B:** `{ "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-229" }` (7.5 HIGH, 6/8 metrics match NIST)
- **ScoreGap:** `{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cwe": "CWE-312"}` (9.8 CRITICAL, 8/8 metrics match NIST)

## CVE-2026-59275 (published 2026-08-27)

```text
Vulnerability description:
A single hostile AMQP message can terminate the entire consumer JVM (System.exit(99)), not just the listener thread — full availability loss for every workload co-located in that process.
Spring AMQP 4.1.0
Spring AMQP 4.0.0 - 4.0.4
Spring AMQP 3.2.0 - 3.2.12
Spring AMQP 2.4.18 and earlier
```

- **NIST:** `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H` = 4.9 MEDIUM; CWE none
- **Base Qwen3-1.7B:** `{ "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cwe": "CWE-226" }` (7.5 HIGH, 5/8 metrics match NIST)
- **ScoreGap:** `{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "cwe": "CWE-476"}` (7.5 HIGH, 7/8 metrics match NIST)

## CVE-2026-70355 (published 2026-08-11)

```text
Vulnerability description:
Improper neutralization of input during web page generation ('cross-site scripting') in Microsoft Office SharePoint allows an authorized attacker to elevate privileges over a network.
```

- **NIST:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:N` = 8.7 HIGH; CWE none
- **Base Qwen3-1.7B:** `{ "vector": "CVSS:3.1/AV:N/AC:L/PR:NORMAL/UI:NEED/ S:LOW/C:HIGH/I:LOW/A:HIGH", "cwe": "CWE-2014-3006" }` (no valid vector)
- **ScoreGap:** `{"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", "cwe": "CWE-79"}` (9.0 CRITICAL, 7/8 metrics match NIST)
