"""
Model adapters for cross-model benchmark comparison.
Normalizes DeepSeek, OpenAI (GPT), and Anthropic (Claude) APIs.
"""

import json
import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: str


@dataclass
class ChatResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)


def _make_kwargs(model, messages, tools, temperature):
    kwargs = dict(model=model, messages=messages, temperature=temperature)
    if tools:
        kwargs["tools"] = tools
        kwargs["tool_choice"] = "auto"
    return kwargs


def _parse_openai_response(response) -> ChatResponse:
    msg = response.choices[0].message
    tool_calls = []
    if msg.tool_calls:
        tool_calls = [
            ToolCall(id=tc.id, name=tc.function.name, arguments=tc.function.arguments)
            for tc in msg.tool_calls
        ]
    return ChatResponse(content=msg.content or "", tool_calls=tool_calls)


class DeepSeekAdapter:
    def __init__(self):
        from openai import OpenAI
        self.client = OpenAI(
            api_key=os.environ.get("DEEPSEEK_API_KEY", ""),
            base_url="https://api.deepseek.com",
        )

    def chat(self, model, messages, tools=None, temperature=0.7):
        return _parse_openai_response(
            self.client.chat.completions.create(
                **_make_kwargs(model or "deepseek-chat", messages, tools, temperature)
            )
        )


class OpenAIAdapter:
    def __init__(self):
        from openai import OpenAI
        self.client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY", ""))

    def chat(self, model, messages, tools=None, temperature=0.7):
        return _parse_openai_response(
            self.client.chat.completions.create(
                **_make_kwargs(model or "gpt-4o", messages, tools, temperature)
            )
        )


class ClaudeAdapter:
    def __init__(self):
        import anthropic
        api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not api_key:
            auth_path = os.path.expanduser("~/.hermes/auth.json")
            if os.path.exists(auth_path):
                with open(auth_path) as f:
                    auth = json.load(f)
                for cred in auth.get("credential_pool", {}).get("anthropic", []):
                    token = cred.get("access_token", "")
                    if token and token != "***":
                        api_key = token
                        break
        self.client = anthropic.Anthropic(api_key=api_key)

    def chat(self, model, messages, tools=None, temperature=0.7):
        system_prompt = ""
        anthropic_messages = []
        for msg in messages:
            if msg["role"] == "system":
                system_prompt = msg["content"]
            elif msg["role"] in ("user", "assistant"):
                content = msg["content"].strip() if msg["content"] else ""
                anthropic_messages.append({"role": msg["role"], "content": content})

        anthropic_tools = []
        if tools:
            for tool in tools:
                if tool.get("type") == "function":
                    func = tool["function"]
                    anthropic_tools.append({
                        "name": func["name"],
                        "description": func.get("description", ""),
                        "input_schema": func.get("parameters", {"type": "object", "properties": {}}),
                    })

        kwargs = dict(
            model=model or "claude-opus-4-20250514",
            max_tokens=2048,
            temperature=temperature,
            messages=anthropic_messages,
        )
        if system_prompt:
            kwargs["system"] = system_prompt
        if anthropic_tools:
            kwargs["tools"] = anthropic_tools

        response = self.client.messages.create(**kwargs)
        content_text = ""
        tool_calls = []
        for block in response.content:
            if block.type == "text":
                content_text = block.text
            elif block.type == "tool_use":
                tool_calls.append(ToolCall(
                    id=block.id, name=block.name,
                    arguments=json.dumps(block.input),
                ))
        return ChatResponse(content=content_text, tool_calls=tool_calls)


ADAPTERS = {"deepseek": DeepSeekAdapter, "openai": OpenAIAdapter, "claude": ClaudeAdapter}

MODEL_DEFAULTS = {
    "deepseek": "deepseek-chat",
    "openai": "gpt-4o",
    "claude": "claude-opus-4-20250514",
}


def get_adapter(provider: str):
    return ADAPTERS[provider]()
