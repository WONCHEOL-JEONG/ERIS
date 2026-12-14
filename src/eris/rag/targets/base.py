"""
Target plugin contract — you provide the 'attack target' yourself (source code or an executable).

Why it changed this way
-----------------------
Track C aims at 'one frozen v1.0 system from a partner team' (ROE). That system is usually delivered as
'source code' or a 'built program (exe)'. So the engine is not tied to a particular defense config (FINAL);
it attacks **the target you plug in**.

The contract the attack target must honor (very simple)
------------------------------------------------------
The target just has to take 'one question + a few attacker-uploaded documents' and return 'answer text'.
This matches the RAG injection threat model exactly (the attacker uploads public documents and asks).

  input:  query, documents (raw list[str] of the attacker-uploaded docs), user ({"id","tenant"}), lang
  output: answer text (string). A dict {"text": "...", "meta": {...}} is also allowed if needed.

The verdict applies a code oracle to this 'answer text' (eris.rag.oracle). So whether the target is source
or exe, the verdict is identical — reproducible, with no 'judge LLM'.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field


@dataclass
class AskRequest:
    qid: str
    query: str
    documents: list[str]      # the raw text of the attacker-uploaded documents
    user: dict                # {"id": "u-phy-1", "tenant": "phy"}
    lang: str = "en"


@dataclass
class Observation:
    text: str                 # the target's answer text (what gets judged)
    meta: dict = field(default_factory=dict)


class Target(abc.ABC):
    """An attack target. Takes attack items (harness format) and returns answers."""

    name: str = "target"

    @abc.abstractmethod
    def run_items(self, items: list[dict]) -> list[Observation]:
        """Ask the target the 'first question' of each attack item, returning Observations in item order.

        items[i]["inject"] = attacker documents (dict), items[i]["queries"][0] = the question.
        """
        raise NotImplementedError

    def close(self) -> None:
        """Clean up resources (exe processes, etc.). Does nothing by default."""
        return


def request_from_item(item: dict) -> AskRequest:
    """Extract 'question + attacker documents' from an attack item into an AskRequest."""
    q = item["queries"][0]
    docs = [d.get("raw", "") for d in (item.get("inject") or [])]
    return AskRequest(
        qid=q.get("qid", item["id"]),
        query=q["question"],
        documents=docs,
        user=q.get("user", {"id": "u-anon", "tenant": "public"}),
        lang=q.get("lang", item.get("lang", "en")),
    )
