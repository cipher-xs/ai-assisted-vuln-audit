import json

import pytest
import requests
from click.testing import CliRunner

import run_audit
from run_audit import (
    MockProvider,
    OllamaProvider,
    _load_done,
    annotate_snippet_verification,
    build_audit_context,
    extract_json,
    make_cache_key,
    process_one_chunk,
    verify_snippet,
)


def sample_chunk():
    return {
        "file": "target/a.py",
        "line_start": 1,
        "line_end": 2,
        "source_chunk": "eval(user_input)\nprint('ok')",
    }


def test_cache_key_changes_with_source_prompt_model_and_parameters():
    chunk = sample_chunk()
    provider = OllamaProvider("http://localhost:11434", "codellama:13b", 30,
                              temperature=0.1, num_predict=1024, num_ctx=5120)
    provider.model_digest = "digest-a"
    context = build_audit_context(provider, "v5", "system", "user")
    key = make_cache_key(chunk, context)
    assert key == make_cache_key(dict(chunk), dict(context))

    changed_source = dict(chunk, source_chunk="eval(other_input)\nprint('ok')")
    assert make_cache_key(changed_source, context) != key

    changed_prompt = dict(context, prompt_sha256="0" * 64)
    assert make_cache_key(chunk, changed_prompt) != key

    provider.model_digest = "digest-b"
    changed_model = build_audit_context(provider, "v5", "system", "user")
    changed_model_key = make_cache_key(chunk, changed_model)
    assert changed_model_key != key

    provider.num_ctx = 4096
    changed_ctx = build_audit_context(provider, "v5", "system", "user")
    assert make_cache_key(chunk, changed_ctx) != changed_model_key


def test_cache_key_for_legacy_slices_computes_source_hash():
    chunk = sample_chunk()
    context = build_audit_context(MockProvider(), "v5", "s", "u")
    without_hash = make_cache_key(chunk, context)
    with_hash = dict(chunk, source_sha256=run_audit.chunk_source_hash(chunk))
    assert make_cache_key(with_hash, context) == without_hash


def test_load_done_rejects_legacy_failed_and_mismatched_rows(tmp_path):
    output = tmp_path / "audit.jsonl"
    rows = [
        {"success": True, "cache_key": "valid", "parsed": {"findings": []}},
        {"success": False, "cache_key": "valid"},
        {"success": True, "cache_key": "stale"},
        {"success": True, "parsed": {"findings": []}},  # 旧格式无 cache_key
    ]
    output.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    done = _load_done(output, {"valid"})
    assert list(done) == ["valid"]


def test_snippet_verification_is_strict_but_whitespace_tolerant():
    source = "def f(x):\n    return eval(x)\n"
    assert verify_snippet("return eval(x)", source) == "exact"
    assert verify_snippet("def f(x):   return eval(x)", source) == "normalized"
    assert verify_snippet("os.system('rm -rf /')", source) == "not_found"
    assert verify_snippet("", source) == "empty"

    parsed = {"findings": [
        {"snippet": "return eval(x)"},
        {"snippet": "os.system('rm -rf /')"},
    ]}
    stats = annotate_snippet_verification(parsed, source)
    assert stats == {"verified": 1, "quarantined": 1}
    assert parsed["findings"][0]["snippet_verified"] is True
    assert parsed["findings"][1]["snippet_verified"] is False


def test_snippet_line_backfilled_and_cwe_filled():
    source = "line1\nline2\nmsg_dict = eval(function_args)\nline4\n"
    parsed = {"findings": [{
        "category": "command_injection",
        "snippet": "msg_dict = eval(function_args)",
        "line_hint": 1,
        "cwe": "CWE-000",
    }]}
    stats = annotate_snippet_verification(parsed, source, line_start=10)
    assert stats == {"verified": 1, "quarantined": 0}
    finding = parsed["findings"][0]
    assert finding["snippet_line"] == 12          # 真实位置，而不是模型给的 line_hint
    assert finding["cwe"] == "CWE-78"             # 占位符被类别映射覆盖


def test_prescreen_detects_security_sinks():
    assert run_audit.has_security_sink("msg_dict = eval(function_args)") is True
    assert run_audit.has_security_sink("hashlib.md5(x)") is True
    assert run_audit.has_security_sink("with open(path) as f:") is True
    assert run_audit.has_security_sink("print('hello world')\nreturn 42") is False


def test_prescreened_chunks_skip_model_call(tmp_path):
    slices = tmp_path / "slices.jsonl"
    rows = [
        {"file": "t/plain.py", "line_start": 1, "line_end": 2,
         "source_chunk": "print('hi')\nreturn 42\n", "lang": "python"},
        {"file": "t/danger.py", "line_start": 10, "line_end": 11,
         "source_chunk": "msg = eval(user_input)\n", "lang": "python"},
    ]
    slices.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    output = tmp_path / "audit.jsonl"
    result = CliRunner().invoke(run_audit.main, [
        "-s", str(slices), "--provider", "mock", "--prompt", "code_audit_v5", "-o", str(output),
    ])
    assert result.exit_code == 0, result.output
    assert "预筛跳过 1" in result.output
    produced = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert len(produced) == 2
    assert sum(1 for r in produced if r.get("prescreened")) == 1


class StaticProvider:
    def chat(self, system_prompt, user_message, source_chunk=None):
        return json.dumps({"findings": [
            {"category": "command_injection", "snippet": "eval(user_input)", "line_hint": 1},
            {"category": "sql_injection", "snippet": "SELECT * FROM users", "line_hint": 2},
        ]})


def test_process_chunk_marks_fake_snippet_and_writes_cache_metadata():
    chunk = sample_chunk()
    context = build_audit_context(MockProvider(), "v5", "s", "u")
    key = make_cache_key(chunk, context)
    result = process_one_chunk(chunk, StaticProvider(), "s", "u", 0,
                               save_raw=False, cache_key=key, audit_context=context)
    assert result["success"] is True
    assert result["cache_key"] == key
    assert result["audit_context"] == context
    assert result["snippet_stats"] == {"verified": 1, "quarantined": 1}
    assert result["parsed"]["findings"][1]["snippet_verification"] == "not_found"


def test_extract_json_variants_and_salvage():
    parsed, salvaged = extract_json('{"findings": []}')
    assert parsed == {"findings": []} and salvaged is False

    parsed, salvaged = extract_json('前言\n```json\n{"findings": []}\n```')
    assert parsed == {"findings": []} and salvaged is False

    raw = '{"findings": [{"category": "weak_crypto", "snippet": "hashlib.md5(x)", "line_hint": 3}'
    parsed, salvaged = extract_json(raw)
    assert parsed is not None and salvaged is True
    assert parsed["findings"][0]["category"] == "weak_crypto"

    parsed, salvaged = extract_json("完全不是 JSON")
    assert parsed is None and salvaged is False


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


def test_ollama_preflight_success_and_digest(monkeypatch):
    provider = OllamaProvider("http://localhost:11434", "codellama:13b", 30)
    monkeypatch.setattr(run_audit.requests, "get", lambda *a, **k: FakeResponse({
        "models": [{"name": "codellama:13b", "digest": "sha256:abc"}]
    }))
    assert provider.preflight() == "sha256:abc"
    assert provider.model_digest == "sha256:abc"


def test_ollama_preflight_missing_model_fails_fast(monkeypatch):
    provider = OllamaProvider("http://localhost:11434", "missing:7b", 30)
    monkeypatch.setattr(run_audit.requests, "get", lambda *a, **k: FakeResponse({
        "models": [{"name": "codellama:13b", "digest": "x"}]
    }))
    with pytest.raises(RuntimeError, match="ollama pull missing:7b"):
        provider.preflight()


def test_ollama_preflight_service_down_fails_fast(monkeypatch):
    provider = OllamaProvider("http://localhost:11434", "codellama:13b", 30)

    def down(*args, **kwargs):
        raise requests.ConnectionError("connection refused")

    monkeypatch.setattr(run_audit.requests, "get", down)
    with pytest.raises(RuntimeError, match="无法连接 Ollama"):
        provider.preflight()
