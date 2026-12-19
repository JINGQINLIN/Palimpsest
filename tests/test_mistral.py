"""Mistral protocol translation, exercised through the real Anthropic SDK."""
from __future__ import annotations

import json
import unittest

import anthropic
import httpx
from anthropic import beta_tool

from pipeline.llm import LLMClient, OutputLimitError, TokenUsage
from pipeline.mistral import MistralTransport, is_mistral


def reply(content, finish="stop", calls=None, cached=0) -> httpx.Response:
    return httpx.Response(200, json={
        "id": "x", "model": "m", "object": "chat.completion",
        "choices": [{"index": 0, "finish_reason": finish,
                     "message": {"role": "assistant", "content": content, "tool_calls": calls}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 10,
                  "prompt_tokens_details": {"cached_tokens": cached}},
    })


def call(arguments: str, call_id: str = "abc123def") -> dict:
    return {"id": call_id, "type": "function", "function": {"name": "add", "arguments": arguments}}


@beta_tool
def add(a: int, b: int) -> str:
    """Add two integers."""
    return str(a + b)


class MistralTests(unittest.TestCase):
    def client(self, *responses: httpx.Response, **kwargs) -> LLMClient:
        self.sent: list[httpx.Request] = []
        queue = list(responses)

        def handle(request: httpx.Request) -> httpx.Response:
            self.sent.append(request)
            return queue.pop(0)

        llm = LLMClient("secret", "https://api.mistral.ai/v1", "m", **kwargs)
        llm.client = llm.client.with_options(
            max_retries=0,
            http_client=httpx.Client(transport=MistralTransport(
                httpx.Client(transport=httpx.MockTransport(handle)))),
        )
        return llm

    def body(self, index: int = -1) -> dict:
        return json.loads(self.sent[index].content)

    def test_only_the_mistral_host_is_translated(self) -> None:
        self.assertTrue(is_mistral("https://api.mistral.ai/v1"))
        self.assertTrue(is_mistral("https://api.mistral.ai"))
        self.assertFalse(is_mistral("https://open.bigmodel.cn/api/anthropic"))

    def test_complete_reads_text_after_thinking_and_counts_usage(self) -> None:
        thinking = {"type": "thinking", "thinking": [{"type": "text", "text": "hmm"}]}
        llm = self.client(reply([thinking, {"type": "text", "text": "OK"}], cached=40),
                          thinking_type="enabled", reasoning_effort="high")
        text, usage = llm.complete("hi")
        self.assertEqual(text, "OK")
        self.assertEqual(usage, TokenUsage(input=60, output=10, cache_read=40))
        self.assertEqual(str(self.sent[0].url), "https://api.mistral.ai/v1/chat/completions")
        self.assertEqual(self.sent[0].headers["authorization"], "Bearer secret")
        self.assertEqual(self.body()["reasoning_effort"], "high")
        self.assertNotIn("thinking", self.body())

    def test_truncated_answer_is_rejected(self) -> None:
        thinking = {"type": "thinking", "thinking": [{"type": "text", "text": "hmm"}]}
        llm = self.client(reply([thinking, {"type": "text", "text": "par"}], finish="length"))
        with self.assertRaisesRegex(OutputLimitError, "3 characters of thinking, 3 of answer") as caught:
            llm.complete("hi", max_tokens=100)
        self.assertEqual(caught.exception.usage, TokenUsage(input=100, output=10))

    def test_more_output_doubles_the_limit_of_a_copy(self) -> None:
        llm = self.client(reply("OK"), reply("OK"))
        llm.with_more_output().complete("hi", max_tokens=32768)
        self.assertEqual(self.body()["max_tokens"], 65536)
        llm.complete("hi", max_tokens=32768)
        self.assertEqual(self.body()["max_tokens"], 32768)

    def test_tool_round_trip_keeps_reasoning_and_system_prompt(self) -> None:
        thinking = {"type": "thinking", "thinking": [{"type": "text", "text": "add them"}]}
        llm = self.client(
            reply([thinking], "tool_calls", [call('{"a": 1, "b": 2}', "id1"), call('{"a": 3, "b": 4}', "id2")]),
            reply("3 and 7"),
        )
        text, usage = llm.run_agent("go", tools=[add], system=[{"type": "text", "text": "sys"}])
        self.assertEqual((text, usage.input), ("3 and 7", 200))
        self.assertEqual(self.body()["tools"][0]["function"]["name"], "add")
        messages = self.body()["messages"]
        self.assertEqual([m["role"] for m in messages], ["system", "user", "assistant", "tool", "tool"])
        self.assertEqual(messages[2]["content"], [thinking])
        self.assertEqual([(m["tool_call_id"], m["content"]) for m in messages[3:]], [("id1", "3"), ("id2", "7")])

    def test_malformed_tool_arguments_are_reported_to_the_model(self) -> None:
        llm = self.client(reply(None, "tool_calls", [call('{"a": 1,')]), reply("sorry"))
        llm.run_agent("go", tools=[add])
        self.assertTrue(self.body()["messages"][-1]["content"].startswith("Error:"))

    def test_json_sent_as_an_object_fits_a_string_parameter(self) -> None:
        @beta_tool
        def save(sections_json: str) -> str:
            """Save JSON text."""
            return f"saved {json.loads(sections_json)['a']}"

        saved = {"id": "i", "type": "function",
                 "function": {"name": "save", "arguments": '{"sections_json": {"a": 1}}'}}
        llm = self.client(reply(None, "tool_calls", [saved]), reply("done"))
        llm.run_agent("go", tools=[save])
        self.assertEqual(self.body()["messages"][-1]["content"], "saved 1")

    def test_api_errors_keep_their_type(self) -> None:
        llm = self.client(httpx.Response(429, json={"message": "slow down"}))
        with self.assertRaises(anthropic.RateLimitError):
            llm.complete("hi")


if __name__ == "__main__":
    unittest.main()
