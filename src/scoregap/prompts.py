"""The single source of truth for what the model sees.

Base and fine-tuned models get the *same* system prompt and the same user-message
format, so before/after comparisons differ only in the weights (and, for the
few-shot baseline, in the added example turns).
"""

from __future__ import annotations

import json

SYSTEM_PROMPT = (
    "You are ScoreGap, a vulnerability analyst. Read the vulnerability description and answer with only "
    "a JSON object containing the CVSS v3.1 base vector that NIST NVD analysts would assign and the CWE "
    "they would assign:\n"
    '{"vector": "CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_", "cwe": "CWE-_"}\n'
    "Allowed values: AV N|A|L|P, AC L|H, PR N|L|H, UI N|R, S U|C, C H|L|N, I H|L|N, A H|L|N. "
    'Use "NVD-CWE-noinfo" when the weakness cannot be determined from the description.'
)


def user_message(description: str) -> str:
    """`description` must already be cleaned with scoregap.data.textprep.model_input()."""
    return "Vulnerability description:\n" + description


def answer(vector: str, cwe: str) -> str:
    return json.dumps({"vector": vector, "cwe": cwe})


def chat(description: str, few_shot: list[dict] | None = None) -> list[dict]:
    """Messages for one prediction. few_shot items: {"description", "vector", "cwe"}."""
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    for ex in few_shot or []:
        messages.append({"role": "user", "content": user_message(ex["description"])})
        messages.append({"role": "assistant", "content": answer(ex["vector"], ex["cwe"])})
    messages.append({"role": "user", "content": user_message(description)})
    return messages


def training_example(description: str, vector: str, cwe: str) -> dict:
    return {"messages": chat(description) + [{"role": "assistant", "content": answer(vector, cwe)}]}
