# Methodology and OWASP risk mapping

## Methodology
The scanner applies fixed regular-expression patterns to two separate fields: untrusted input and illustrative model output. Each match creates a finding with a rule identifier, risk theme and defensive recommendation. Results are triage signals only.

## Mapping used in this lab
| Lab check | OWASP LLM risk theme | Defensive focus |
|---|---|---|
| Prompt-injection indicators | LLM01: Prompt Injection | Treat external content as untrusted; enforce instruction boundaries and tool permissions. |
| Potential secret or email disclosure | LLM02: Sensitive Information Disclosure | Minimise sensitive context, apply access controls and redact outputs. |
| Active HTML/script output | LLM05: Improper Output Handling | Contextual output encoding, sanitisation and safe downstream handling. |

## Limitations
Pattern matching cannot understand intent or context. It may miss obfuscated attacks and may flag harmless examples. This lab does not test model behaviour, retrieval pipelines, agent tools, authorisation, training data or infrastructure. It is not a compliance assessment.
