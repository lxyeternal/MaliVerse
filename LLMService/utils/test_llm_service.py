#!/usr/bin/env python3
"""
Lightweight manual tester for the LLMService REST API.

Usage examples:
    python test_llm_service.py
    python test_llm_service.py --base-url http://127.0.0.1:8002 --prompt "hello"
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List

import requests


def _post_json(url: str, payload: Dict[str, Any], timeout: int = 120) -> Dict[str, Any]:
    """Send POST request and handle basic errors."""
    try:
        response = requests.post(
            url,
            headers={"Content-Type": "application/json"},
            data=json.dumps(payload),
            timeout=timeout,
        )
    except requests.RequestException as exc:
        raise SystemExit(f"Request to {url} failed: {exc}") from exc

    if response.status_code != 200:
        try:
            detail = response.json()
        except ValueError:
            detail = response.text
        raise SystemExit(f"{url} returned {response.status_code}: {detail}")

    try:
        return response.json()
    except ValueError as exc:
        raise SystemExit(f"Failed to decode JSON from {url}: {exc}") from exc


def run_query(base_url: str, prompt: str, system_prompt: str, max_tokens: int) -> Dict[str, Any]:
    """Call the /query endpoint with a simple system + user message."""
    payload = {
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ],
        "max_tokens": max_tokens,
    }
    url = f"{base_url.rstrip('/')}/query"
    return _post_json(url, payload)


def run_embedding(base_url: str, text: str) -> Dict[str, Any]:
    """Call the /embedding endpoint."""
    payload = {"text": text}
    url = f"{base_url.rstrip('/')}/embedding"
    return _post_json(url, payload)


def main(argv: List[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Exercise LLMService query + embedding endpoints.")
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8002",
        help="LLMService base URL (default: %(default)s)",
    )
    parser.add_argument(
        "--prompt",
        default="请用两句话介绍一下 MaliVerse 平台。",
        help="User prompt for the /query request.",
    )
    parser.add_argument(
        "--system-prompt",
        default="You are a helpful assistant that responds in concise Chinese.",
        help="System prompt for the /query request.",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=512,
        help="Max tokens for the generation request.",
    )
    parser.add_argument(
        "--embedding-text",
        default="MaliVerse provides a unified platform for security analysis.",
        help="Text used for the embedding test.",
    )
    args = parser.parse_args(argv)

    print(f"== Query test -> {args.base_url}/query")
    query_resp = run_query(args.base_url, args.prompt, args.system_prompt, args.max_tokens)
    print(json.dumps(query_resp, ensure_ascii=False, indent=2))

    print("\n== Embedding test -> {}/embedding".format(args.base_url.rstrip("/")))
    embed_resp = run_embedding(args.base_url, args.embedding_text)
    print(f"Embedding dimension: {len(embed_resp.get('embedding', []))}")
    print(json.dumps(embed_resp, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])

