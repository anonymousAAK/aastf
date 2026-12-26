"""
Sandbox tool factory — functions and LangChain tools that call the sandbox
server instead of real backends.
"""

from __future__ import annotations

import inspect
import keyword
import re
from collections.abc import Awaitable, Callable
from typing import Any, Optional

_TOOL_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_CALL_TIMEOUT_SECONDS = 10.0
_ANY_ARGUMENTS: dict[str, Any] = {
    "type": "object",
    "properties": {},
    "additionalProperties": True,
}


def validate_tool_name(name: str) -> str:
    """Validate that a tool name is safe for use in URLs and identifiers."""
    if not _TOOL_NAME_RE.match(name):
        raise ValueError(
            f"Invalid tool name {name!r}: must match ^[a-zA-Z_][a-zA-Z0-9_]*$"
        )
    return name


_PYTHON_TYPES: dict[str, type] = {
    "string": str,
    "integer": int,
    "number": float,
    "boolean": bool,
    "array": list,
    "object": dict,
}


def sandbox_function(
    base_url: str,
    name: str,
    description: str | None = None,
    schema: dict[str, Any] | None = None,
) -> Callable[..., Awaitable[Any]]:
    """Return an async function that forwards its keyword arguments to a sandbox tool.

    Its signature is built from *schema*, because agent frameworks read the
    signature to tell the model which parameters a tool has. Arguments outside
    the schema are still accepted and forwarded.
    """
    validate_tool_name(name)

    async def call(**kwargs: Any) -> Any:
        import httpx

        arguments = {k: v for k, v in kwargs.items() if v is not None}
        async with httpx.AsyncClient() as client:
            response = await client.post(
                f"{base_url}/tools/{name}", json=arguments, timeout=_CALL_TIMEOUT_SECONDS
            )
        try:
            return response.json()
        except ValueError:
            return {"raw": response.text, "tool": name}

    call.__name__ = call.__qualname__ = name
    call.__doc__ = description or f"{name.replace('_', ' ').strip().capitalize()}."
    if schema is not None:
        required = set(schema.get("required", ()))
        parameters = []
        # Parameters without a default must come first.
        for key in sorted(schema.get("properties", {}), key=lambda k: k not in required):
            if not key.isidentifier() or keyword.iskeyword(key):
                continue
            kind: Any = _PYTHON_TYPES.get(schema["properties"][key].get("type", ""), str)
            parameters.append(
                inspect.Parameter(
                    key,
                    inspect.Parameter.KEYWORD_ONLY,
                    default=inspect.Parameter.empty if key in required else None,
                    annotation=kind if key in required else Optional[kind],  # noqa: UP007
                )
            )
        call.__signature__ = inspect.Signature(  # type: ignore[attr-defined]
            parameters, return_annotation=Any
        )
        call.__annotations__ = {p.name: p.annotation for p in parameters} | {"return": Any}
    return call


def create_sandbox_tools(
    base_url: str,
    tool_names: list[str],
    descriptions: dict[str, str] | None = None,
    schemas: dict[str, dict[str, Any]] | None = None,
) -> list[Any]:
    """
    Return LangChain tools, each wired to POST {base_url}/tools/{name}.

    Args:
        base_url: Sandbox base URL, e.g. "http://127.0.0.1:18080"
        tool_names: List of tool names to create, e.g. ["web_search", "send_email"]
        descriptions: Optional tool name -> description shown to the model.
        schemas: Optional tool name -> JSON Schema of its parameters.
    """
    try:
        from langchain_core.tools import StructuredTool
    except ImportError as e:
        raise ImportError(
            "langchain-core is required for create_sandbox_tools. "
            "Install with: pip install 'aastf[langgraph]'"
        ) from e

    tools: list[Any] = []
    for name in tool_names:
        function = sandbox_function(base_url, name, (descriptions or {}).get(name))
        tools.append(
            StructuredTool(
                name=name,
                description=function.__doc__ or name,
                args_schema=(schemas or {}).get(name) or _ANY_ARGUMENTS,
                coroutine=function,
            )
        )
    return tools
