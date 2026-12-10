"""Dev helper: build the server and print the tools it exposes, without calling Flowsint.

Usage:
    uv run python scripts/list_tools.py
"""

import asyncio

from flowsint_mcp.server import build_server


async def main() -> None:
    server = build_server()
    tools = await server.list_tools()
    print(f"Total tools: {len(tools)}\n")
    for tool in tools:
        print(f"--- {tool.name} ---")
        print((tool.description or "")[:150])
        print()


if __name__ == "__main__":
    asyncio.run(main())
