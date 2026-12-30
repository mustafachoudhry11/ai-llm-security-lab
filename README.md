# AI & LLM Security Lab

A defensive, offline portfolio lab for testing common risks in LLM-enabled applications with synthetic prompts and outputs.

## Security checks
- Prompt-injection indicators in untrusted input.
- Potential sensitive-data exposure in model output.
- Unsafe output patterns that may require validation or sanitisation.
- Human-review guidance and OWASP LLM risk mapping.

## Scope and limitations
This is a deterministic pattern-matching demonstration, not a production security scanner or an actual LLM. It does not call an AI provider, execute model output, access external systems or guarantee detection. Pattern matches are triage signals for human review, and false positives and false negatives are possible.

## Run locally
Requires Python 3.10+ and no third-party packages.

```bash
python -m unittest discover -s tests -v
python src/scanner.py --input samples/test-cases.json --output scan-report.json
```

## OWASP mapping
The documentation maps the lab checks to relevant OWASP Top 10 for LLM Applications risk themes. A mapping is an educational reference, not a claim of full coverage or compliance.

## Safe testing
All examples are fictional. Do not paste real credentials, personal data, confidential prompts or production model outputs into this public repository.
