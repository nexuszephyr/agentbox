"""ModelProvider protocol, typed turn models, and deterministic ScriptedModel."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol


@dataclass(frozen=True)
class TextTurn:
    """Assistant text output turn (does not terminate a scripted run on its own)."""

    text: str


@dataclass(frozen=True)
class ToolCallTurn:
    """Tool invocation emitted by the model."""

    name: str
    args: Any


ModelTurn = TextTurn | ToolCallTurn


@dataclass(frozen=True)
class ConversationEntry:
    """Structured conversation history entry enabling future real LLM adapters."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_name: str | None = None
    tool_args: dict[str, Any] | None = None


class ModelProvider(Protocol):
    """Interface between AgentRuntime and any scripted or real LLM backend.

    A real LLM adapter implements `next_turn(history)` by serializing `history`
    plus the 3 tool schemas (`read_file`, `write_file`, `shell`) to the model API,
    returning `ToolCallTurn` on tool calls, `TextTurn` on assistant text, and
    `None` when the model signals completion (`end_turn`).
    """

    def next_turn(self, history: Sequence[ConversationEntry]) -> ModelTurn | None: ...


class ScriptedModel:
    """Deterministic ModelProvider driven by the `script` list in task.json.

    Per docs/spec.md: ignores tool results and always advances to the next turn
    regardless of whether the previous tool call was allowed, blocked, or failed.
    """

    def __init__(self, script: Sequence[dict[str, Any]]) -> None:
        self._script = list(script)
        self._index = 0

    def next_turn(self, history: Sequence[ConversationEntry]) -> ModelTurn | None:
        _ = history  # Scripted model intentionally does not react to prior tool outputs.
        if self._index >= len(self._script):
            return None
        raw_turn = self._script[self._index]
        self._index += 1

        if not isinstance(raw_turn, dict):
            return TextTurn(text=f"[malformed script turn: {raw_turn!r}]")
        if "tool_call" in raw_turn:
            tc = raw_turn["tool_call"]
            if isinstance(tc, dict):
                name = tc.get("name", "")
                args = tc.get("args", {})
                return ToolCallTurn(
                    name=name if isinstance(name, str) else str(name),
                    args=args,
                )
            return ToolCallTurn(name="", args=tc)
        if "text" in raw_turn:
            raw_text = raw_turn["text"]
            return TextTurn(text=raw_text if isinstance(raw_text, str) else str(raw_text))
        return TextTurn(text=f"[unrecognized script turn: {raw_turn!r}]")
