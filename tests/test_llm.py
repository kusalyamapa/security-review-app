"""Tests for the Gemini wrapper using a fake SDK client: no network, no key."""
import pytest

from app.llm import GeminiLLM, LLMError, get_llm


class Call:
    def __init__(self, name, args):
        self.name, self.args = name, args


class FakeResponse:
    def __init__(self, calls):
        self.function_calls = calls


class FakeModels:
    def __init__(self, outcome):
        self.outcome, self.seen = outcome, []

    def generate_content(self, model, contents, config):
        self.seen.append((model, contents, config))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


class FakeClient:
    def __init__(self, outcome):
        self.models = FakeModels(outcome)


def llm_with(outcome):
    client = FakeClient(outcome)
    return GeminiLLM("key", "test-model", client=client), client


def test_choose_skills_parses_function_call():
    llm, client = llm_with(FakeResponse([Call("select_skills", {"skills": ["secrets", "config"]})]))
    assert llm.choose_skills({"dockerfiles": 1}) == ["secrets", "config"]
    model, contents, config = client.models.seen[0]
    assert model == "test-model" and '"dockerfiles": 1' in contents
    assert config.tool_config.function_calling_config.mode.value == "ANY"       # call is forced
    assert config.automatic_function_calling.disable is True                    # we run the tools, not the SDK
    assert config.tools[0].function_declarations[0].name == "select_skills"


def test_prioritise_parses_function_call_and_restricts_ids():
    resp = FakeResponse([Call("report_priorities", {"priorities": [{"finding_id": "F2", "why": "bad"}]})])
    llm, client = llm_with(resp)
    assert llm.prioritise([{"id": "F1"}, {"id": "F2"}]) == [{"id": "F2", "why": "bad"}]
    schema = client.models.seen[0][2].tools[0].function_declarations[0].parameters
    assert schema.properties["priorities"].items.properties["finding_id"].enum == ["F1", "F2"]


@pytest.mark.parametrize("outcome", [
    FakeResponse([]), FakeResponse(None), FakeResponse([Call("other_tool", {"x": 1})]),
    FakeResponse([Call("select_skills", {})]), FakeResponse([Call("select_skills", {"skills": "secrets"})])])
def test_bad_model_answers_raise_llm_error(outcome):
    llm, _ = llm_with(outcome)
    with pytest.raises(LLMError):
        llm.choose_skills({})


def test_sdk_errors_become_llm_error():
    llm, _ = llm_with(RuntimeError("429 quota exceeded"))
    with pytest.raises(LLMError, match="429"):
        llm.choose_skills({})


def test_get_llm_needs_a_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert get_llm() is None
    monkeypatch.setenv("GEMINI_API_KEY", "abc")
    assert isinstance(get_llm(), GeminiLLM)


# ---------------------------------------------------- retries and thinking
class CodedError(Exception):
    def __init__(self, code):
        super().__init__(f"error {code}")
        self.code = code


class FlakyModels(FakeModels):
    """Fails with the given errors first, then answers."""
    def __init__(self, errors, outcome):
        super().__init__(outcome)
        self.errors = list(errors)

    def generate_content(self, model, contents, config):
        if self.errors:
            self.seen.append((model, contents, config))
            raise self.errors.pop(0)
        return super().generate_content(model, contents, config)


GOOD = FakeResponse([Call("select_skills", {"skills": ["secrets"]})])


def flaky_llm(errors):
    client = FakeClient(GOOD)
    client.models = FlakyModels(errors, GOOD)
    return GeminiLLM("key", "m", client=client), client


def test_one_retry_on_temporary_server_error(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    llm, client = flaky_llm([CodedError(504)])
    assert llm.choose_skills({}) == ["secrets"]
    assert len(client.models.seen) == 2


def test_gives_up_after_one_retry(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    llm, client = flaky_llm([CodedError(504), CodedError(504)])
    with pytest.raises(LLMError, match="504"):
        llm.choose_skills({})
    assert len(client.models.seen) == 2


def test_no_retry_for_permanent_errors(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    llm, client = flaky_llm([CodedError(400)])
    with pytest.raises(LLMError):
        llm.choose_skills({})
    assert len(client.models.seen) == 1


def test_thinking_level_is_only_sent_when_configured():
    llm, client = llm_with(GOOD)
    llm.choose_skills({})
    assert client.models.seen[0][2].thinking_config is None
    client2 = FakeClient(GOOD)
    GeminiLLM("k", "m", client=client2, thinking_level="minimal").choose_skills({})
    assert client2.models.seen[0][2].thinking_config.thinking_level.value == "MINIMAL"


def test_get_llm_reads_thinking_level_from_env(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "abc")
    monkeypatch.setenv("GEMINI_THINKING_LEVEL", "Low")
    assert get_llm().thinking_level == "low"
